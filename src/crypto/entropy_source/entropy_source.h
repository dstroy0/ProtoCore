// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_ENTROPY_SOURCE_H
#define PROTOCORE_ENTROPY_SOURCE_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

#if PROTOCORE_ENABLE_ENTROPY_SOURCE

EMBED_BEGIN_DECLS

/**
 * @file entropy_source.h
 * @brief The entropy source of NIST SP 800-90B over the noise seam of the platform.
 *
 * The noise source is the seam protocore_platform_noise_fill of hw_caps_prototypes.h. It gives raw octet samples, and
 * the vendor states their assessed min-entropy H in PROTOCORE_NOISE_SOURCE_MIN_ENTROPY, in eighths of a bit. This
 * module runs the two approved continuous health tests of sec 4.4 on each sample:
 * - The Repetition Count Test (sec 4.4.1) fails when one value repeats PROTOCORE_ENTROPY_RCT_CUTOFF times in a row.
 * - The Adaptive Proportion Test (sec 4.4.2) fails when the first value of a window of 512 samples occurs
 *   @ref EntropySourceNs::apt_cutoff times in that window.
 *
 * The cutoffs hold the false positive probability of each test at 2^-40 per sample, the low end of the range of
 * sec 4.3 item 3. A false alarm stops the approved generator. Thus the lower rate stops a sound source less often.
 *
 * @ref EntropySourceNs::get is the Get_entropy_bitstring process of SP 800-90C sec 3.1. Before the first output, it
 * runs the startup test of sec 4.3 item 4 over PROTOCORE_ENTROPY_STARTUP_SAMPLES samples, and discards them. A failed
 * health test is a persistent failure: the source gives no output, and each call refuses. @ref EntropySourceNs::test
 * is the on-demand test of sec 4.3 item 5. It starts the health tests again, runs the startup test, and gives the
 * source back when the test passes.
 *
 * The module holds one state, because the platform has one noise source and the continuous tests must see each
 * consecutive sample. The state is in a span from the persistent end of the secure pool. One call runs at a time.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief The false positive probability of each health test: 2^-40 per sample. */
#define PROTOCORE_ENTROPY_ALPHA_LOG2 40u
/** @brief The window of the Adaptive Proportion Test for a source with more than two values (sec 4.4.2). */
#define PROTOCORE_ENTROPY_APT_WINDOW 512u
/** @brief The samples of the startup test and of the on-demand test (sec 4.3 item 4). */
#define PROTOCORE_ENTROPY_STARTUP_SAMPLES 1024u
/** @brief The cutoff of the Repetition Count Test: C = 1 + ceil(40 / H) (sec 4.4.1). */
#define PROTOCORE_ENTROPY_RCT_CUTOFF                                                                                   \
    (1u + (8u * PROTOCORE_ENTROPY_ALPHA_LOG2 + PROTOCORE_ENTROPY_MIN_ENTROPY - 1u) / PROTOCORE_ENTROPY_MIN_ENTROPY)
/** @brief The most bits of min-entropy of one request. */
#define PROTOCORE_ENTROPY_BITS_MAX 4096u

/** @brief The states of the source. */
#define PROTOCORE_ENTROPY_UNTESTED 0u ///< no pass of the startup test
#define PROTOCORE_ENTROPY_READY 1u    ///< the startup test passed, and no health test failed after it
#define PROTOCORE_ENTROPY_FAILED 2u   ///< a health test failed: the persistent failure of sec 4.3 item 2

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*get)(uint8_t *, uint32_t);
    embed_bool (*test)(void);
    uint8_t (*state)(void);
    uint16_t (*apt_cutoff)(uint8_t);
} EntropySourceNs;
PROTOCORE_NS_LAYOUT(EntropySourceNs, get, test, state, apt_cutoff);

/**
 * @brief Get_entropy_bitstring (SP 800-90C sec 3.1): samples that carry @p bits of min-entropy.
 * @param out   PROTOCORE_ENTROPY_SAMPLES(@p bits) octets out
 * @param bits  the min-entropy that the caller asks for: 1 to PROTOCORE_ENTROPY_BITS_MAX
 * @return EMBED_FALSE when the platform has no noise source, the seam gives no samples, the startup test fails, or a
 *         health test fails. The call writes zeros over @p out then.
 */
embed_bool protocore_entropy_source_get(uint8_t *out, uint32_t bits);

/**
 * @brief The on-demand test (sec 4.3 item 5): start the health tests again, and run the startup test.
 * @return EMBED_TRUE when the startup test passes. The source is then ready, after a failure too.
 */
embed_bool protocore_entropy_source_test(void);

/** @brief PROTOCORE_ENTROPY_UNTESTED, _READY or _FAILED. */
uint8_t protocore_entropy_source_state(void);

/**
 * @brief The cutoff of the Adaptive Proportion Test: C = 1 + CRITBINOM(512, 2^-H, 1 - 2^-40) (sec 4.4.2).
 * @param min_entropy  H in eighths of a bit: 1 to 64
 * @return the cutoff, or 0 for @p min_entropy out of range
 */
uint16_t protocore_entropy_source_apt_cutoff(uint8_t min_entropy);

/** @brief Module namespace. */
PROTOCORE_NS EntropySourceNs EntropySource PROTOCORE_UNUSED = {.get = protocore_entropy_source_get,
                                                               .test = protocore_entropy_source_test,
                                                               .state = protocore_entropy_source_state,
                                                               .apt_cutoff = protocore_entropy_source_apt_cutoff};

EMBED_END_DECLS

#endif // PROTOCORE_ENABLE_ENTROPY_SOURCE

#endif // PROTOCORE_ENTROPY_SOURCE_H
