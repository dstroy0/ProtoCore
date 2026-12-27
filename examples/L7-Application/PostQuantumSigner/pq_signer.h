// Copyright (C) 2026 Douglas Quigg (dstroy0) <dquigg123@gmail.com>
// SPDX-License-Identifier: AGPL-3.0-or-later WITH AdditionRef-Game-exception

/**
 * @file pq_signer.h
 * @brief A signature service over HTTP with ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128f (FIPS 205).
 *
 * The sketch PostQuantumSigner.ino and the host program examples/host/PostQuantumSigner both compile pq_signer.c. Thus
 * the check of the host program runs the code that the board runs.
 *
 * The routes:
 * - GET /mldsa/pk and GET /slhdsa/pk send the public key, as the raw octets of FIPS 204 sec 7.2 and FIPS 205 sec 9.1.
 * - POST /mldsa/sign and POST /slhdsa/sign sign the body, and send the signature. The form is pure, and the context is
 *   empty (FIPS 204 Algorithm 2, FIPS 205 Algorithm 22).
 * - POST /mldsa/verify and POST /slhdsa/verify take a body of the public key, then the signature, then the message.
 *   The answer is 200 when the signature verifies, 403 when it does not, and 400 for a body too short to hold a key
 *   and a signature.
 *
 * @author  Douglas Quigg (dstroy0)
 * @date    2026
 */

#ifndef PQ_SIGNER_H
#define PQ_SIGNER_H

#include "protocore.h"

EMBED_BEGIN_DECLS

/**
 * @brief The seeds of the two keys: xi of ML-DSA (32 octets), then SK.seed, SK.prf and PK.seed of SLH-DSA (16 octets
 *        each).
 */
#define PQ_SIGNER_SEED_BYTES 80u

/**
 * @brief Makes the two key pairs from @p seeds, and adds the six routes.
 *
 * The call copies nothing of @p seeds. The caller wipes them after the call.
 * @param seeds  PQ_SIGNER_SEED_BYTES octets
 * @return EMBED_FALSE when the cellblocks of the signer do not hold the keys, or a key generation fails.
 */
embed_bool pq_signer_begin(const embed_u8 *seeds);

EMBED_END_DECLS

#endif // PQ_SIGNER_H
