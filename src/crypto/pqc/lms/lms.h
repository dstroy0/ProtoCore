// ProtoCore v2.0.0 - Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

#ifndef PROTOCORE_LMS_H
#define PROTOCORE_LMS_H

#include "protocore_config.h" // the entry point: protocore_types.h for the widths

EMBED_BEGIN_DECLS

/**
 * @file lms.h
 * @brief LMS and HSS signature verification (RFC 8554, RFC 9858, NIST SP 800-208).
 *
 * The verifier of the Leighton-Micali hash-based signature. @ref LmsNs::lms_verify checks one LMS tree, and
 * @ref LmsNs::hss_verify checks the hierarchy of RFC 8554 sec 6, of one to eight levels.
 *
 * The module knows each type code of RFC 8554 sec 4.1 and 5.1, and of RFC 9858 sec 2 and 3:
 * - SHA-256 with n = 32: LM-OTS 1 to 4, LMS 5 to 9;
 * - SHA-256/192 with n = 24: LM-OTS 5 to 8, LMS 10 to 14;
 * - SHAKE256/256 with n = 32: LM-OTS 9 to 12, LMS 15 to 19;
 * - SHAKE256/192 with n = 24: LM-OTS 13 to 16, LMS 20 to 24.
 *
 * The LMS and the LM-OTS type of one key use the same hash and the same width. The verifier refuses a key that mixes
 * them.
 *
 * The module has no signer. SP 800-208 sec 8.1 puts the key generation and the signature of a stateful scheme in a
 * hardware cryptographic module. Thus a device that only verifies a firmware image or a certificate needs this half
 * only.
 *
 * @c work is PROTOCORE_LMS_BORROW bytes the CALLER took. The call does not keep it after it returns. All the inputs are
 * public. Thus the borrow need not come from the secure arena.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

/** @brief The bytes of the identifier I of an LMS key. */
#define PROTOCORE_LMS_I_LEN 16

/** @brief The most levels of an HSS key (RFC 8554 sec 6). */
#define PROTOCORE_HSS_MAX_LEVELS 8

/** @brief Dispatch table. Code addresses it by offset. Thus the asserts below pin the layout. */
typedef struct
{
    embed_bool (*lms_verify)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
    embed_bool (*hss_verify)(uint8_t *, const uint8_t *, size_t, const uint8_t *, size_t, const uint8_t *, size_t);
} LmsNs;
PROTOCORE_NS_LAYOUT(LmsNs, lms_verify, hss_verify);

/**
 * @brief Verify one LMS signature (RFC 8554 sec 5.4.2).
 * @param work     PROTOCORE_LMS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pub      the LMS public key: u32str(type) || u32str(otstype) || I || T[1]
 * @param pub_len  its length, 24 + m
 * @param msg      the message
 * @param msg_len  its length
 * @param sig      the LMS signature: u32str(q) || lmots_signature || u32str(type) || path
 * @param sig_len  its length, which must be exact
 * @return EMBED_TRUE when the signature is valid. EMBED_FALSE for a bad signature, a bad length or an unknown type.
 */
embed_bool protocore_lms_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len);

/**
 * @brief Verify one HSS signature (RFC 8554 sec 6.3).
 * @param work     PROTOCORE_LMS_BORROW bytes the caller took. The call does not keep it after it returns.
 * @param pub      the HSS public key: u32str(L) || the LMS public key of the top level
 * @param pub_len  its length
 * @param msg      the message
 * @param msg_len  its length
 * @param sig      the HSS signature: u32str(Nspk) || the signed public keys || the LMS signature of the bottom level
 * @param sig_len  its length, which must be exact
 * @return EMBED_TRUE when each level verifies. EMBED_FALSE for a bad signature, a bad length or an unknown type.
 */
embed_bool protocore_hss_verify(uint8_t *work, const uint8_t *pub, size_t pub_len, const uint8_t *msg, size_t msg_len,
                                const uint8_t *sig, size_t sig_len);

/** @brief Module namespace. */
PROTOCORE_NS LmsNs Lms PROTOCORE_UNUSED = {.lms_verify = protocore_lms_verify, .hss_verify = protocore_hss_verify};

EMBED_END_DECLS

#endif // PROTOCORE_LMS_H
