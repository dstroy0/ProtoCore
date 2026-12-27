// ProtoCore v2.0.5 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file host_xmss_signer.h
 * @brief The host model of the hardware module that holds XMSS keys (NIST SP 800-208 sec 8.1).
 *
 * An env reaches it when it states PROTOCORE_PLATFORM_HAS_VENDOR_XMSS_SIGN 1 and links host_xmss_signer.c. The model
 * answers the three seams of hw_caps_prototypes.h with a software signer over the primitives of xmss.h. Thus a host
 * suite drives the sign entry of the XMSS module, its check of each signature, and its refusals.
 *
 * The model makes keys from a seed, as RFC 8391 sec 4.1.7 and the reference implementation do. A test loads a key
 * with the seed and the index of a published vector. The signature must then equal the published octets.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PROTOCORE_HOST_XMSS_SIGNER_H
#define PROTOCORE_HOST_XMSS_SIGNER_H

#include "protocore_config.h" // the entry point: the widths

EMBED_BEGIN_DECLS

/** @brief The number of keys that the model holds. */
#define PROTOCORE_HOST_XMSS_SLOTS 2u

/**
 * @brief Make key number @p key from @p seed, and set its next index to @p index.
 * @param key    the number of the key, below PROTOCORE_HOST_XMSS_SLOTS
 * @param oid    the OID of the set
 * @param multi  1 for an XMSS^MT OID, 0 for an XMSS OID
 * @param seed   SK_SEED || SK_PRF || PUB_SEED, 3n octets
 * @param index  the index of the next signature
 * @return 0 for a key number out of range or an OID with no approval
 */
int protocore_host_xmss_load(embed_u32 key, embed_u32 oid, embed_u8 multi, const embed_u8 *seed, embed_u64 index);

/** @brief Remove key number @p key from the model. */
void protocore_host_xmss_clear(embed_u32 key);

/** @brief Change one bit of the next signature of key @p key, as a module with a fault would. */
void protocore_host_xmss_fault_next(embed_u32 key);

/** @brief The index of the next signature of key @p key. */
embed_u64 protocore_host_xmss_index(embed_u32 key);

EMBED_END_DECLS

#endif // PROTOCORE_HOST_XMSS_SIGNER_H
