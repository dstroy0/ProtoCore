// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception
//
// Host tests of the SP 800-90B entropy source (crypto/entropy_source/entropy_source.h) over the host model of
// host_noise_source.h. The model is uniform: 8 bits of min-entropy per sample. Thus the cutoffs are 6 for the
// Repetition Count Test and 19 for the Adaptive Proportion Test.
//
// The suite computes each cutoff of the Adaptive Proportion Test again from the binomial distribution. It checks that
// method against the five non-binary rows of SP 800-90B Table 2 first. Then it drives each fault of the model through
// the source. The tests run in order, and they share the one state of the source.

#include "crypto/entropy_source/entropy_source.h"
#include "memoria_operor/memoria_operor.h"
#include "test/core_setup/hal/host/host_noise_source.h"

#include <math.h>
#include <unity.h>

void setUp(void)
{
}
void tearDown(void)
{
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
}

// The most samples of one request in this suite.
#define SOURCE_OUT_MAX 512u

static uint8_t g_out[SOURCE_OUT_MAX];
static uint8_t g_zero[SOURCE_OUT_MAX];

// The smallest C with P(X >= C) <= 2^-alpha_log2, X ~ Binomial(512, 2^-h_bits). The sum runs from the top of the
// tail, where the terms are smallest.
static uint16_t binomial_cutoff(double h_bits, double alpha_log2)
{
    const double window = (double)PROTOCORE_ENTROPY_APT_WINDOW;
    const double probability = pow(2.0, -h_bits);
    const double alpha = pow(2.0, -alpha_log2);
    double tail = 0.0;
    uint16_t cutoff = (uint16_t)(PROTOCORE_ENTROPY_APT_WINDOW + 1u);
    for (int32_t count = (int32_t)PROTOCORE_ENTROPY_APT_WINDOW; count >= 0; count--)
    {
        const double hits = (double)count;
        tail += exp(lgamma(window + 1.0) - lgamma(hits + 1.0) - lgamma(window - hits + 1.0) + hits * log(probability) +
                    (window - hits) * log1p(-probability));
        if (tail > alpha)
        {
            break;
        }
        cutoff = (uint16_t)count; // count is in [0, 512] here
    }
    return cutoff;
}

// The method gives the cutoffs of SP 800-90B Table 2 at alpha = 2^-20.
void test_method_against_table_2(void)
{
    TEST_ASSERT_EQUAL_UINT16(410u, binomial_cutoff(0.5, 20.0));
    TEST_ASSERT_EQUAL_UINT16(311u, binomial_cutoff(1.0, 20.0));
    TEST_ASSERT_EQUAL_UINT16(177u, binomial_cutoff(2.0, 20.0));
    TEST_ASSERT_EQUAL_UINT16(62u, binomial_cutoff(4.0, 20.0));
    TEST_ASSERT_EQUAL_UINT16(13u, binomial_cutoff(8.0, 20.0));
}

// Each entry of the table of the module is the cutoff of the method at alpha = 2^-40. A min-entropy out of range has
// no cutoff.
void test_apt_cutoffs(void)
{
    for (uint8_t eighths = 1u; eighths <= 64u; eighths++)
    {
        TEST_ASSERT_EQUAL_UINT16_MESSAGE(binomial_cutoff((double)eighths / 8.0, 40.0),
                                         EntropySource.apt_cutoff(eighths), "H in eighths of a bit");
    }
    TEST_ASSERT_EQUAL_UINT16(0u, EntropySource.apt_cutoff(0u));
    TEST_ASSERT_EQUAL_UINT16(0u, EntropySource.apt_cutoff(65u));
}

// The cutoff of the Repetition Count Test is 1 + ceil(40 / H). At H = 8 it is 6, as in the example of sec 4.4.1.
void test_rct_cutoff(void)
{
    TEST_ASSERT_EQUAL_UINT32(1u + (uint32_t)ceil(40.0 / ((double)PROTOCORE_NOISE_SOURCE_MIN_ENTROPY / 8.0)),
                             PROTOCORE_ENTROPY_RCT_CUTOFF);
    TEST_ASSERT_EQUAL_UINT32(6u, PROTOCORE_ENTROPY_RCT_CUTOFF);
}

// The first request runs the startup test over 1024 samples and discards them. The next request takes only its own
// samples.
void test_startup_before_first_output(void)
{
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_ENTROPY_UNTESTED, EntropySource.state());
    TEST_ASSERT_TRUE(EntropySource.get(g_out, 384u));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_ENTROPY_READY, EntropySource.state());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_STARTUP_SAMPLES + PROTOCORE_ENTROPY_SAMPLES(384u),
                             protocore_host_noise_samples());
    TEST_ASSERT_TRUE(EntropySource.get(g_out, 256u));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_STARTUP_SAMPLES + PROTOCORE_ENTROPY_SAMPLES(384u) +
                                 PROTOCORE_ENTROPY_SAMPLES(256u),
                             protocore_host_noise_samples());
}

// A request for no bits, for more than the bound, or to a NULL output fails, and takes no samples.
void test_bad_requests(void)
{
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_FALSE(EntropySource.get(g_out, 0u));
    TEST_ASSERT_FALSE(EntropySource.get(g_out, PROTOCORE_ENTROPY_BITS_MAX + 1u));
    TEST_ASSERT_FALSE(EntropySource.get(NULL, 256u));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_noise_samples());
}

// A stuck source fails the Repetition Count Test. The failure is persistent: each request fails, and writes zeros
// over its output, until the on-demand test passes.
void test_stuck_source(void)
{
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_STUCK);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xA5, .bytes = sizeof(g_out));
    TEST_ASSERT_FALSE(EntropySource.get(g_out, 384u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_zero, g_out, PROTOCORE_ENTROPY_SAMPLES(384u));
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_ENTROPY_FAILED, EntropySource.state());
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_SAMPLES(384u), protocore_host_noise_samples());

    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_FALSE(EntropySource.get(g_out, 256u));
    TEST_ASSERT_EQUAL_UINT32(0u, protocore_host_noise_samples());
    TEST_ASSERT_TRUE(EntropySource.test());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_ENTROPY_READY, EntropySource.state());
    TEST_ASSERT_TRUE(EntropySource.get(g_out, 256u));
}

// A source that gives 0x00 at each other sample passes the Repetition Count Test, and fails the Adaptive Proportion
// Test in the first window. Thus the startup test stops before its last sample.
void test_biased_source(void)
{
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_BIASED);
    TEST_ASSERT_FALSE(EntropySource.test());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_ENTROPY_FAILED, EntropySource.state());
    TEST_ASSERT_LESS_THAN_UINT32(PROTOCORE_ENTROPY_APT_WINDOW, protocore_host_noise_samples());
    TEST_ASSERT_FALSE(EntropySource.get(g_out, 256u));

    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_TRUE(EntropySource.test());
}

// A source that gives no samples fails each request, and the on-demand test. It sends no samples to the output.
void test_silent_source(void)
{
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SILENT);
    EMBED_CALL(memor.set, MemoriaCfg, .dst = g_out, .val = 0xA5, .bytes = sizeof(g_out));
    TEST_ASSERT_FALSE(EntropySource.get(g_out, 256u));
    TEST_ASSERT_EQUAL_HEX8_ARRAY(g_zero, g_out, PROTOCORE_ENTROPY_SAMPLES(256u));
    TEST_ASSERT_FALSE(EntropySource.test());
    TEST_ASSERT_EQUAL_UINT8(PROTOCORE_ENTROPY_UNTESTED, EntropySource.state());

    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_TRUE(EntropySource.get(g_out, 256u));
    TEST_ASSERT_EQUAL_UINT32(PROTOCORE_ENTROPY_STARTUP_SAMPLES + PROTOCORE_ENTROPY_SAMPLES(256u),
                             protocore_host_noise_samples());
}

// The largest request takes its whole count of samples, and two requests differ.
void test_largest_request(void)
{
    static uint8_t s_large[PROTOCORE_ENTROPY_SAMPLES(PROTOCORE_ENTROPY_BITS_MAX)];
    protocore_host_noise_mode(PROTOCORE_HOST_NOISE_SOUND);
    TEST_ASSERT_TRUE(EntropySource.get(s_large, PROTOCORE_ENTROPY_BITS_MAX));
    TEST_ASSERT_EQUAL_UINT32(sizeof(s_large), protocore_host_noise_samples());
    TEST_ASSERT_TRUE(EntropySource.get(g_out, 256u));
    TEST_ASSERT_NOT_EQUAL(
        0, EMBED_CALL(memor.cmp, MemoriaCfg, .src = s_large, .other = g_out, .bytes = PROTOCORE_ENTROPY_SAMPLES(256u)));
}
