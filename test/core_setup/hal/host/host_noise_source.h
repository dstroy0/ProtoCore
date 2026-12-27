// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_noise_source.h
 * @brief The host model of a physical noise source (NIST SP 800-90B sec 2.2).
 *
 * An env reaches it when it states PROTOCORE_PLATFORM_HAS_VENDOR_NOISE_SOURCE 1 and links host_noise_source.c. The
 * model answers the seam protocore_platform_noise_fill of hw_caps_prototypes.h. A suite sets a mode. The model then
 * gives the samples of a sound source, or of a source with a fault that a health test must find. In the last mode, it
 * gives no samples.
 *
 * The samples of the sound mode come from a xorshift generator. They are not secret, and no key from a host build
 * must ever leave a test.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOST_NOISE_SOURCE_H
#define PROTOCORE_HOST_NOISE_SOURCE_H

#include "protocore_config.h" // the entry point: the widths

EMBED_BEGIN_DECLS

/** @brief The modes of the model. */
#define PROTOCORE_HOST_NOISE_SOUND 0u  ///< uniform octets: 8 bits of min-entropy each
#define PROTOCORE_HOST_NOISE_STUCK 1u  ///< one value each time: the fault of the Repetition Count Test
#define PROTOCORE_HOST_NOISE_BIASED 2u ///< 0x00 at each even sample: the fault of the Adaptive Proportion Test
#define PROTOCORE_HOST_NOISE_SILENT 3u ///< no samples: the seam fails

/**
 * @brief Set the mode of the model, and start its sample count at 0.
 * @param mode  PROTOCORE_HOST_NOISE_SOUND, _STUCK, _BIASED or _SILENT
 */
void protocore_host_noise_mode(embed_u8 mode);

/** @brief The samples that the model gave since the last mode change. */
embed_u32 protocore_host_noise_samples(void);

EMBED_END_DECLS

#endif // PROTOCORE_HOST_NOISE_SOURCE_H
