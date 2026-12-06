// ProtoCore v1.0.16 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later

#ifndef PROTOCORE_XMSS_H
#define PROTOCORE_XMSS_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file xmss.h
 * @brief XMSS and XMSS^MT signature verification (RFC 8391, NIST SP 800-208).
 *
 * The verifier of the eXtended Merkle Signature Scheme. @ref XmssNs::xmss_verify checks one XMSS tree, and
 * @ref XmssNs::xmssmt_verify checks the multi-tree variant of RFC 8391 sec 4.2.
 *
 * The module knows the parameter sets that SP 800-208 sec 5 approves. Each uses the Winternitz parameter w = 16:
 * - XMSS SHA2_h_256 (OID 1 to 3) and SHA2_h_192 (OID 13 to 15), for h = 10, 16, 20;
 * - XMSS SHAKE256_h_256 (OID 16 to 18) and SHAKE256_h_192 (OID 19 to 21);
 * - XMSS^MT SHA2_h/d_256 (OID 1 to 8) and SHA2_h/d_192 (OID 0x21 to 0x28);
 * - XMSS^MT SHAKE256_h/d_256 (OID 0x29 to 0x30) and SHAKE256_h/d_192 (OID 0x31 to 0x38).
 *
 * The heights h/d of each XMSS^MT group are 20/2, 20/4, 40/2, 40/4, 40/8, 60/3, 60/6 and 60/12.
 *
 * A set of 192 bits uses the leftmost 24 octets of the hash, and a pad of 4 octets (SP 800-208 sec 5).
 *
 * The module has no signer. SP 800-208 sec 8.1 puts the key generation and the signature of a stateful scheme in a
 * hardware cryptographic module.
 *
 * @c work is PROTOCORE_XMSS_BORROW bytes the CALLER took. The call does not keep it after it returns. All the inputs
 * are public. Thus the borrow need not come from the secure arena.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*xmss_verify)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
    embed_bool (*xmssmt_verify)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
} XmssNs;
PROTOCORE_NS_LAYOUT(XmssNs, xmss_verify, xmssmt_verify);

/**
 * @brief Verify one XMSS signature (RFC 8391 Algorithm 14).
 * @param work     PROTOCORE_XMSS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pub      the public key: u32str(OID) || root || SEED
 * @param pub_len  its length, 4 + 2n
 * @param msg      the message
 * @param msg_len  its length
 * @param sig      the signature: u32str(idx) || r || the WOTS+ signature || the authentication path
 * @param sig_len  its length, which must be exact
 * @return EMBED_TRUE when the signature is valid. EMBED_FALSE for a bad signature, a bad length or an unknown OID.
 */
embed_bool protocore_xmss_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                                 const uint8_t *sig, size_t sig_len);

/**
 * @brief Verify one XMSS^MT signature (RFC 8391 Algorithm 17).
 * @param work     PROTOCORE_XMSS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pub      the public key: u32str(OID) || root || SEED
 * @param pub_len  its length, 4 + 2n
 * @param msg      the message
 * @param msg_len  its length
 * @param sig      the signature: idx in ceil(h/8) octets || r || one reduced XMSS signature for each layer
 * @param sig_len  its length, which must be exact
 * @return EMBED_TRUE when the signature is valid. EMBED_FALSE for a bad signature, a bad length or an unknown OID.
 */
embed_bool protocore_xmssmt_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg,
                                   size_t msg_len, const uint8_t *sig, size_t sig_len);

/** @brief Module namespace. */
PROTOCORE_NS XmssNs Xmss PROTOCORE_UNUSED = {.xmss_verify = protocore_xmss_verify,
                                             .xmssmt_verify = protocore_xmssmt_verify};

EMBED_END_DECLS

#endif // PROTOCORE_XMSS_H
