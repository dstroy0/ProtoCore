// ProtoCore v2.0.3 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file entropy_source.c
 * @brief The entropy source of SP 800-90B sec 4.3 and 4.4. See entropy_source.h.
 *
 * The span holds the state of the two health tests and the place of the startup samples. Each sample goes through
 * both tests before any output. A failure writes zeros over the samples of that request, as SP 800-90C sec 3.1 item
 * 4 requires.
 */

#include "protocore_config.h" // the entry point: the enable gate below, the widths, and the noise seam

#if PROTOCORE_ENABLE_ENTROPY_SOURCE

#include "crypto/entropy_source/entropy_source.h"
#include "locus_carcerum/locus_carcerum.h" // mmgr_buf_zero: the wipe the compiler cannot drop
#include "server/core/worker/worker.h"     // The cellblock that holds the span of the source.

EMBED_BEGIN_DECLS

// The cutoffs of the Adaptive Proportion Test for W = 512 and a false positive probability of 2^-40, for H = h / 8
// bits, h = 1 to 64. Each is the smallest C with P(X >= C) <= 2^-40, X ~ Binomial(512, 2^-H). The host suite computes
// each entry again, and checks its method against the five non-binary rows of SP 800-90B Table 2.
static const uint16_t ENTROPY_APT_CUTOFFS[64] = {
    506u, 483u, 458u, 432u, 406u, 382u, 358u, 336u, 315u, 296u, 277u, 260u, 244u, 229u, 215u, 201u,
    189u, 178u, 167u, 157u, 148u, 139u, 131u, 123u, 116u, 109u, 103u, 97u,  92u,  87u,  82u,  78u,
    74u,  70u,  66u,  63u,  60u,  57u,  54u,  51u,  49u,  47u,  44u,  42u,  41u,  39u,  37u,  35u,
    34u,  33u,  31u,  30u,  29u,  28u,  27u,  26u,  25u,  24u,  23u,  22u,  21u,  21u,  20u,  19u,
};
#define ENTROPY_APT_CUTOFF (ENTROPY_APT_CUTOFFS[PROTOCORE_ENTROPY_MIN_ENTROPY - 1u])

// The state of the source and of its two health tests. It sits at ENTROPY_OFF_CTX in the span.
typedef struct
{
    uint8_t state;      ///< PROTOCORE_ENTROPY_UNTESTED, _READY or _FAILED
    uint8_t rct_value;  ///< A of the Repetition Count Test: the last sample
    uint8_t apt_value;  ///< A of the Adaptive Proportion Test: the first sample of the window
    uint16_t rct_count; ///< B of the Repetition Count Test. 0 before the first sample.
    uint16_t apt_count; ///< B of the Adaptive Proportion Test
    uint16_t apt_index; ///< the place of the next sample in the window. 0 starts a new window.
} EntropySourceCtx;

// The span, split: the context, then the place of the startup samples.
#define ENTROPY_OFF_CTX 0u
#define ENTROPY_OFF_CHUNK 16u
#define ENTROPY_CHUNK_LEN 64u
EMBED_STATIC_ASSERT(sizeof(EntropySourceCtx) <= ENTROPY_OFF_CHUNK, "the entropy source context passes its place");
EMBED_STATIC_ASSERT(ENTROPY_OFF_CHUNK + ENTROPY_CHUNK_LEN <= PROTOCORE_ENTROPY_SOURCE_BORROW,
                    "PROTOCORE_ENTROPY_SOURCE_BORROW is short of the context and the startup samples - raise it in "
                    "feature_en_error.h");
EMBED_STATIC_ASSERT(PROTOCORE_ENTROPY_STARTUP_SAMPLES % ENTROPY_CHUNK_LEN == 0u,
                    "the startup samples are not a whole count of chunks");

// The cellblock of the span, apart from the secure arena. See PROTOCORE_CELLBLOCK_BYTES.
PROTOCORE_POOL_STORAGE(entropy_source_span_cells, PROTOCORE_CELLBLOCK_BYTES(PROTOCORE_ENTROPY_SOURCE_BORROW));
LocusCarcerum(entropy_source_span_site, MMGR_MAXIMUM_SECURITY(entropy_source_span_cells));

// The one owned instance, private to this TU: the pointer to the bytes this module took for itself.
typedef struct
{
    uint8_t *span; ///< PROTOCORE_ENTROPY_SOURCE_BORROW persistent bytes
} EntropySourceOwnCtx;
static EntropySourceOwnCtx s_entropy_source;

// The span, taken once from the persistent end of the pool. A new span holds zeros: an untested source.
static uint8_t *entropy_span(void)
{
    if (s_entropy_source.span == NULL)
    {
        s_entropy_source.span = (uint8_t *)protocore_secure_persist_from(
            &entropy_source_span_site.entropy_source_span_cells, PROTOCORE_ENTROPY_SOURCE_BORROW);
    }
    return s_entropy_source.span;
}

static EntropySourceCtx *entropy_ctx(void)
{
    return (EntropySourceCtx *)(void *)(entropy_span() + ENTROPY_OFF_CTX);
}

// @p count raw samples from the seam, or EMBED_FALSE where the platform has no noise source.
static embed_bool entropy_noise(uint8_t *samples, size_t count)
{
#if PROTOCORE_HAS_VENDOR_NOISE_SOURCE
    return protocore_platform_noise_fill(samples, count);
#else
    (void)samples;
    (void)count;
    return EMBED_FALSE;
#endif
}

// One sample through both health tests (sec 4.4.1 and 4.4.2). EMBED_FALSE when a test fails.
static embed_bool entropy_sample_passes(EntropySourceCtx *ctx, uint8_t sample)
{
    if (ctx->rct_count > 0u && sample == ctx->rct_value)
    {
        ctx->rct_count++;
        if (ctx->rct_count >= PROTOCORE_ENTROPY_RCT_CUTOFF)
        {
            return EMBED_FALSE;
        }
    }
    else
    {
        ctx->rct_value = sample;
        ctx->rct_count = 1u;
    }
    if (ctx->apt_index == 0u)
    {
        ctx->apt_value = sample;
        ctx->apt_count = 1u;
        ctx->apt_index = 1u;
        return EMBED_TRUE;
    }
    if (sample == ctx->apt_value)
    {
        ctx->apt_count++;
        if (ctx->apt_count >= ENTROPY_APT_CUTOFF)
        {
            return EMBED_FALSE;
        }
    }
    ctx->apt_index++;
    if (ctx->apt_index == PROTOCORE_ENTROPY_APT_WINDOW)
    {
        ctx->apt_index = 0u;
    }
    return EMBED_TRUE;
}

// Each sample of @p samples through the health tests. Each octet is one step of both tests. A failure is persistent.
static embed_bool entropy_samples_pass(EntropySourceCtx *ctx, const uint8_t *samples, size_t count)
{
    for (size_t at = 0u; at < count; at++)
    {
        if (!entropy_sample_passes(ctx, samples[at]))
        {
            ctx->state = PROTOCORE_ENTROPY_FAILED;
            return EMBED_FALSE;
        }
    }
    return EMBED_TRUE;
}

// --- the entries ------------------------------------------------------------

embed_bool protocore_entropy_source_test(void)
{
    EntropySourceCtx *const ctx = entropy_ctx();
    uint8_t *const chunk = entropy_span() + ENTROPY_OFF_CHUNK;
    ctx->state = PROTOCORE_ENTROPY_UNTESTED;
    ctx->rct_count = 0u;
    ctx->apt_index = 0u;
    for (uint32_t done = 0u; done < PROTOCORE_ENTROPY_STARTUP_SAMPLES; done += ENTROPY_CHUNK_LEN)
    {
        if (!entropy_noise(chunk, ENTROPY_CHUNK_LEN) || !entropy_samples_pass(ctx, chunk, ENTROPY_CHUNK_LEN))
        {
            mmgr_buf_zero(chunk, ENTROPY_CHUNK_LEN);
            return EMBED_FALSE;
        }
    }
    mmgr_buf_zero(chunk, ENTROPY_CHUNK_LEN);
    ctx->state = PROTOCORE_ENTROPY_READY;
    return EMBED_TRUE;
}

embed_bool protocore_entropy_source_get(uint8_t *out, uint32_t bits)
{
    if (!out || bits == 0u || bits > PROTOCORE_ENTROPY_BITS_MAX)
    {
        return EMBED_FALSE;
    }
    EntropySourceCtx *const ctx = entropy_ctx();
    if (ctx->state == PROTOCORE_ENTROPY_FAILED)
    {
        return EMBED_FALSE;
    }
    if (ctx->state == PROTOCORE_ENTROPY_UNTESTED && !protocore_entropy_source_test())
    {
        return EMBED_FALSE;
    }
    const size_t count = PROTOCORE_ENTROPY_SAMPLES(bits);
    if (!entropy_noise(out, count) || !entropy_samples_pass(ctx, out, count))
    {
        mmgr_buf_zero(out, count);
        return EMBED_FALSE;
    }
    return EMBED_TRUE;
}

uint8_t protocore_entropy_source_state(void)
{
    return entropy_ctx()->state;
}

uint16_t protocore_entropy_source_apt_cutoff(uint8_t min_entropy)
{
    if (min_entropy < 1u || min_entropy > 64u)
    {
        return 0u;
    }
    return ENTROPY_APT_CUTOFFS[min_entropy - 1u];
}

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ENTROPY_SOURCE
