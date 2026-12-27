// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_noise_source.c
 * @brief The host model of a physical noise source. See host_noise_source.h.
 *
 * In the biased mode, each even sample is 0x00 and each odd sample comes from the generator. No value repeats long
 * enough for the Repetition Count Test. A window of the Adaptive Proportion Test that starts at an even sample holds
 * 256 zeros, far past each cutoff.
 */

#include "protocore_config.h" // the entry point: the widths and the seams

#if PROTOCORE_HAS_VENDOR_NOISE_SOURCE

#include "test/core_setup/hal/host/host_noise_source.h"

// The value of each sample in the stuck mode.
#define HOST_NOISE_STUCK_VALUE 0x5Au

// The whole state of the model, owned by one instance (internal linkage).
typedef struct
{
    embed_u8 mode;
    embed_u32 samples;
    embed_u32 generator;
} HostNoiseModel;

static HostNoiseModel s_noise = {.mode = PROTOCORE_HOST_NOISE_SOUND, .samples = 0u, .generator = 0x9E3779B9u};

// The next octet of the xorshift generator. Its period is 2^32 - 1.
static embed_u8 host_noise_octet(void)
{
    embed_u32 state = s_noise.generator;
    state ^= state << 13;
    state ^= state >> 17;
    state ^= state << 5;
    s_noise.generator = state;
    return (embed_u8)(state >> 24); // the high octet: the bits that mixed most
}

void protocore_host_noise_mode(embed_u8 mode)
{
    s_noise.mode = mode;
    s_noise.samples = 0u;
}

embed_u32 protocore_host_noise_samples(void)
{
    return s_noise.samples;
}

embed_bool protocore_platform_noise_fill(embed_u8 *samples, embed_word count)
{
    if (s_noise.mode == PROTOCORE_HOST_NOISE_SILENT)
    {
        return EMBED_FALSE;
    }
    for (embed_word at = 0u; at < count; at++)
    {
        embed_u8 sample = host_noise_octet();
        if (s_noise.mode == PROTOCORE_HOST_NOISE_STUCK)
        {
            sample = HOST_NOISE_STUCK_VALUE;
        }
        else if (s_noise.mode == PROTOCORE_HOST_NOISE_BIASED && (s_noise.samples % 2u) == 0u)
        {
            sample = 0x00u;
        }
        samples[at] = sample;
        s_noise.samples++;
    }
    return EMBED_TRUE;
}

#endif // PROTOCORE_HAS_VENDOR_NOISE_SOURCE
